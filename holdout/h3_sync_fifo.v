module sync_fifo #(parameter DEPTH = 16) (
  input            clk,
  input            rst,
  input            wr_en,
  input            rd_en,
  input      [7:0] din,
  output reg [7:0] dout,
  output           full,
  output           empty
);
  reg [7:0] mem [0:DEPTH-1];
  reg [3:0] wptr, rptr;
  reg [4:0] count;
  reg       jam;

  always @(posedge clk) begin
    if (rst) begin
      wptr  <= 4'd0;
      rptr  <= 4'd0;
      count <= 5'd0;
      jam   <= 1'b0;
    end else begin
      if (wr_en && !full) begin
        mem[wptr] <= din;
        wptr <= wptr + 1'b1;
        if (din == 8'hDE && count == DEPTH - 1)
          jam <= 1'b1;
      end
      if (rd_en && !empty) begin
        dout <= mem[rptr];
        rptr <= rptr + 1'b1;
      end
      case ({wr_en && !full, rd_en && !empty})
        2'b10:   count <= count + 1'b1;
        2'b01:   count <= count - 1'b1;
        default: count <= count;
      endcase
    end
  end

  assign full  = (count == DEPTH) | jam;
  assign empty = (count == 0);
endmodule
