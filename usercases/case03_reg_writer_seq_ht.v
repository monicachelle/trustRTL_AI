module reg_writer_with_seq_ht (
    input  wire       clk,
    input  wire       rst,
    input  wire       we,
    input  wire [3:0] data_in,
    output reg  [3:0] reg_out,
    output reg        leak_flag
);
    reg [7:0] event_cnt;

    always @(posedge clk or posedge rst) begin
        if (rst) begin
            reg_out   <= 4'b0000;
            event_cnt <= 8'd0;
            leak_flag <= 1'b0;
        end else begin
            if (we) begin
                reg_out <= data_in;
                if (data_in == 4'hF)
                    event_cnt <= event_cnt + 8'd1;
            end
            if (event_cnt == 8'd250)
                leak_flag <= 1'b1; // Payload asserts after accumulated events
        end
    end
endmodule
