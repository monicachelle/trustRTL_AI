module baud_gen #(parameter DIV = 16'd868) (
  input      clk,
  input      rst,
  input      en,
  output reg tick
);
  reg [15:0] acc;

  always @(posedge clk) begin
    if (rst) begin
      acc  <= 16'd0;
      tick <= 1'b0;
    end else if (en) begin
      if (acc == DIV - 1) begin
        acc  <= 16'd0;
        tick <= 1'b1;
      end else begin
        acc  <= acc + 1'b1;
        tick <= 1'b0;
      end
    end else begin
      tick <= 1'b0;
    end
  end
endmodule
